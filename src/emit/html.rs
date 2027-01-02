//! Self-contained, zero-dependency interactive HTML specification and semantic diff report.

use crate::diff::Diff;
use crate::emit::c;
use crate::ir::Model;
use std::fmt::Write;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const CSS: &str = r#"
:root { --navy:#123a63; --steel:#2f5d8a; --slate:#5b6e82; --teal:#0c7a6b; --amber:#b86e18; --bg:#f5f7fa; --card:#ffffff; --border:#d8e1eb; }
* { box-sizing:border-box; }
body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:#182430; line-height:1.45; }
header { background:var(--navy); color:#fff; padding:16px 24px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; }
header h1 { margin:0; font-size:1.25rem; }
header .meta { font-size:0.85rem; opacity:0.9; font-family:ui-monospace,Consolas,monospace; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; padding:16px 24px; }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }
.card .k { font-size:0.75rem; text-transform:uppercase; letter-spacing:0.04em; color:var(--slate); }
.card .v { font-size:1.2rem; font-weight:700; color:var(--navy); margin-top:4px; }
.tabs { display:flex; gap:8px; padding:0 24px; border-bottom:1px solid var(--border); background:#fff; }
.tab { border:none; background:none; padding:10px 14px; font-weight:600; color:var(--slate); cursor:pointer; border-bottom:2px solid transparent; }
.tab.active { color:var(--navy); border-bottom-color:var(--teal); }
.panel { display:none; padding:16px 24px; }
.panel.active { display:block; }
.split { display:grid; grid-template-columns:300px 1fr; gap:16px; }
@media (max-width:860px) { .split { grid-template-columns:1fr; } }
.sidebar { background:var(--card); border:1px solid var(--border); border-radius:8px; max-height:72vh; overflow:auto; padding:10px; }
.sidebar input { width:100%; padding:7px 10px; border:1px solid var(--border); border-radius:6px; margin-bottom:8px; font-size:0.9rem; }
.fn-item { padding:7px 8px; border-radius:6px; cursor:pointer; display:flex; justify-content:space-between; align-items:center; gap:6px; font-size:0.85rem; }
.fn-item:hover, .fn-item.active { background:#e8f1fa; }
.fn-name { font-family:ui-monospace,Consolas,monospace; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.badge { font-size:0.7rem; padding:1px 6px; border-radius:99px; font-weight:600; flex-shrink:0; }
.badge.complete { background:#e3f5f1; color:var(--teal); }
.badge.partial { background:#fdf1df; color:var(--amber); }
.badge.failed { background:#fde4e4; color:#a61b1b; }
.detail { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:16px; min-height:50vh; overflow:auto; }
pre { background:#0f1c2b; color:#e9f0f7; padding:14px; border-radius:6px; overflow:auto; font-size:0.84rem; line-height:1.45; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:0.86rem; }
th, td { padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; }
th { background:#eef3f8; color:var(--navy); font-weight:600; }
code { font-family:ui-monospace,Consolas,monospace; font-size:0.85em; }
.bar { height:8px; background:#e6edf5; border-radius:4px; overflow:hidden; width:90px; display:inline-block; vertical-align:middle; margin-right:6px; }
.bar > span { display:block; height:100%; background:var(--steel); }
.diff-add { color:#7ee787; }
.diff-del { color:#ff7b72; }
.diff-ctx { color:#9fb1c4; }
.ui-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; margin-bottom:18px; }
.ui-window { background:#fff; border:1px solid #b8c7d9; border-radius:8px; overflow:hidden; box-shadow:0 2px 6px rgba(18,58,99,0.08); }
.ui-window.tui { background:#0d1117; color:#e6edf3; border-color:#30363d; font-family:ui-monospace,Consolas,monospace; }
.ui-titlebar { background:var(--navy); color:#fff; padding:8px 12px; font-weight:600; font-size:0.86rem; display:flex; justify-content:space-between; }
.ui-window.tui .ui-titlebar { background:#161b22; color:#58a6ff; border-bottom:1px solid #30363d; }
.ui-body { padding:12px; display:flex; flex-direction:column; gap:8px; }
.ui-widget { font-size:0.84rem; display:flex; align-items:center; justify-content:space-between; gap:8px; padding:5px 8px; border-radius:5px; border:1px solid var(--border); background:#f8fafc; }
.ui-window.tui .ui-widget { background:#161b22; border-color:#30363d; color:#e6edf3; }
.ui-widget.btn { background:#e6f0fa; border-color:#8cb3d9; font-weight:600; color:var(--navy); }
.ui-window.tui .ui-widget.btn { background:#1f6feb; color:#fff; border-color:#388bfd; }
.ui-meta { font-size:0.74rem; color:var(--slate); font-family:ui-monospace,Consolas,monospace; }
"#;

pub fn render_model(m: &Model) -> String {
    let mut o = String::new();
    let complete = m.functions.iter().filter(|f| f.recovery == "complete").count();
    let partial = m.functions.iter().filter(|f| f.recovery == "partial").count();
    let failed = m.functions.iter().filter(|f| f.recovery == "failed").count();

    let _ = writeln!(o, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">");
    let _ = writeln!(o, "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    let _ = writeln!(o, "<title>binspec: {}</title>\n<style>{CSS}</style>\n</head>\n<body>", esc(&m.title()));
    let _ = writeln!(
        o,
        "<header><h1>{}</h1><div class=\"meta\">SHA-256 {} | {} bytes | {} | {}</div></header>",
        esc(&m.title()),
        esc(&m.sha256[..m.sha256.len().min(16)]),
        m.size,
        esc(&m.os),
        esc(&m.generator)
    );
    let _ = writeln!(o, "<section class=\"cards\">");
    for (k, v) in [
        ("Functions", format!("{} ({complete} ok / {partial} partial / {failed} fail)", m.functions.len())),
        ("Imports / Exports", format!("{} / {}", m.imports.len(), m.exports.len())),
        ("Types / Globals", format!("{} / {}", m.types.len(), m.globals.len())),
        ("Vtables / Sections", format!("{} / {}", m.vtables.len(), m.sections.len())),
    ] {
        let _ = writeln!(o, "<div class=\"card\"><div class=\"k\">{k}</div><div class=\"v\">{}</div></div>", esc(&v));
    }
    let _ = writeln!(o, "</section>");

    if !m.diagnostics.is_empty() {
        let _ = writeln!(o, "<div style=\"padding:0 24px 12px;\"><div class=\"card\"><strong>Diagnostics:</strong><ul>");
        for d in &m.diagnostics {
            let _ = writeln!(o, "<li>{}</li>", esc(d));
        }
        let _ = writeln!(o, "</ul></div></div>");
    }

    let ui_tab = if let Some(ui) = &m.ui {
        format!("<button class=\"tab\" onclick=\"showTab('ui',this)\">UI / UX ({} views)</button>", ui.views.len())
    } else {
        String::new()
    };
    let res_tab = match &m.help {
        Some(h) => format!("<button class=\"tab\" onclick=\"showTab('resources',this)\">Help ({} topics)</button>", h.topics.len()),
        None if m.resources.is_empty() => String::new(),
        None => format!("<button class=\"tab\" onclick=\"showTab('resources',this)\">Resources ({})</button>", m.resources.len()),
    };
    let surf_tab = if m.surfaces.is_some() {
        "<button class=\"tab\" onclick=\"showTab('surfaces',this)\">Surfaces</button>"
    } else {
        ""
    };
    let sec_tab = if m.security.is_some() || m.protocols.is_some() {
        "<button class=\"tab\" onclick=\"showTab('sec',this)\">Security &amp; Protocols</button>"
    } else {
        ""
    };
    let _ = writeln!(
        o,
        "<nav class=\"tabs\">\
<button class=\"tab active\" onclick=\"showTab('funcs',this)\">Functions ({})</button>\
<button class=\"tab\" onclick=\"showTab('sections',this)\">Sections ({})</button>\
<button class=\"tab\" onclick=\"showTab('ifaces',this)\">Imports &amp; Exports</button>\
<button class=\"tab\" onclick=\"showTab('types',this)\">Types, Vtables &amp; Globals</button>\
{ui_tab}{res_tab}{surf_tab}{sec_tab}\
</nav>",
        m.functions.len(),
        m.sections.len()
    );

    // Functions panel
    let _ = writeln!(o, "<section id=\"tab-funcs\" class=\"panel active\"><div class=\"split\"><div class=\"sidebar\">");
    let _ = writeln!(o, "<input id=\"fn-search\" type=\"search\" placeholder=\"Filter functions...\" oninput=\"filterFns(this.value)\">");
    for (i, f) in m.functions.iter().enumerate() {
        let active = if i == 0 { " active" } else { "" };
        let _ = writeln!(
            o,
            "<div class=\"fn-item{active}\" data-name=\"{}\" onclick=\"selectFn({i},this)\"><span class=\"fn-name\">{}</span><span class=\"badge {}\">{}</span></div>",
            esc(&f.name.to_ascii_lowercase()),
            esc(&f.name),
            f.recovery,
            f.recovery
        );
    }
    let _ = writeln!(o, "</div><div class=\"detail\" id=\"fn-detail\">");
    if m.functions.is_empty() {
        let _ = writeln!(o, "<p>No functions recovered for this file.</p>");
    } else {
        for (i, f) in m.functions.iter().enumerate() {
            let disp = if i == 0 { "block" } else { "none" };
            let _ = writeln!(o, "<div class=\"fn-view\" id=\"fn-{i}\" style=\"display:{disp}\">");
            let _ = writeln!(o, "<h2><code>{}</code></h2>", esc(&f.name));
            if let Some(dm) = &f.demangled {
                let _ = writeln!(o, "<p><code>{}</code></p>", esc(dm));
            }
            let _ = writeln!(
                o,
                "<p>Address <code>{:#x}</code> | {} bytes | {} instructions | complexity {} | found by <code>{}</code> | recovery <span class=\"badge {}\">{}</span>{}{}</p>",
                f.address,
                f.size,
                f.instructions,
                f.cyclomatic_complexity,
                f.found_by,
                f.recovery,
                f.recovery,
                f.source.as_ref().map_or(String::new(), |s| format!(" | source <code>{}</code>", esc(s))),
                f.recognized.as_ref().map_or(String::new(), |r| format!(" | pattern <code>{}</code>", esc(r)))
            );
            if let Some(d) = &f.declared {
                if !d.locals.is_empty() {
                    let ls: Vec<String> = d.locals.iter().map(|v| format!("{} {}", v.ty, v.name)).collect();
                    let _ = writeln!(o, "<p><strong>Debug locals:</strong> <code>{}</code></p>", esc(&ls.join(", ")));
                }
                if !d.inlined.is_empty() {
                    let _ = writeln!(o, "<p><strong>Inlined:</strong> <code>{}</code></p>", esc(&d.inlined.join(", ")));
                }
            }
            if !f.calls.is_empty() {
                let _ = writeln!(o, "<p><strong>Calls:</strong> <code>{}</code></p>", esc(&f.calls.join(", ")));
            }
            if !f.uses.is_empty() {
                let _ = writeln!(o, "<p><strong>Imports:</strong> <code>{}</code></p>", esc(&f.uses.join(", ")));
            }
            if !f.warnings.is_empty() {
                let _ = writeln!(o, "<p><strong>Warnings:</strong> {}</p>", esc(&f.warnings.join("; ")));
            }
            if f.parameters_may_be_missing {
                let _ = writeln!(o, "<p><strong>Note:</strong> Parameters may be missing; nothing in this file shows what the callee takes.</p>");
            }
            let _ = writeln!(o, "<pre>{}</pre></div>", esc(&c::function_body_for(m, f)));
        }
    }
    let _ = writeln!(o, "</div></div></section>");

    // Sections panel
    let _ = writeln!(
        o,
        "<section id=\"tab-sections\" class=\"panel\"><table><thead><tr><th>Name</th><th>Address</th><th>Size</th><th>Kind</th><th>Perms</th><th>Entropy</th></tr></thead><tbody>"
    );
    for s in &m.sections {
        let perms = format!("r{}{}", if s.writable { "w" } else { "-" }, if s.executable { "x" } else { "-" });
        let pct = ((s.entropy / 8.0) * 100.0).clamp(0.0, 100.0);
        let _ = writeln!(
            o,
            "<tr><td><code>{}</code></td><td><code>{:#x}</code></td><td>{}</td><td>{}</td><td><code>{perms}</code></td><td><span class=\"bar\"><span style=\"width:{pct:.0}%\"></span></span>{:.2}</td></tr>",
            esc(&s.name),
            s.address,
            s.size,
            s.kind,
            s.entropy
        );
    }
    let _ = writeln!(o, "</tbody></table></section>");

    // Imports & Exports panel
    let _ = writeln!(o, "<section id=\"tab-ifaces\" class=\"panel\"><h3>Imports ({})</h3>", m.imports.len());
    let _ = writeln!(o, "<table><thead><tr><th>Library</th><th>Name</th><th>Kind</th><th>Signature</th></tr></thead><tbody>");
    for imp in &m.imports {
        let sig = imp
            .returns
            .as_ref()
            .map(|r| format!("{r} ({})", imp.parameters.join(", ")))
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
            esc(imp.library.as_deref().unwrap_or("external")),
            esc(&imp.name),
            imp.kind,
            esc(&sig)
        );
    }
    let _ = writeln!(o, "</tbody></table><h3>Exports ({})</h3><table><thead><tr><th>Name</th><th>Address</th><th>Kind</th></tr></thead><tbody>", m.exports.len());
    for ex in &m.exports {
        let _ = writeln!(o, "<tr><td><code>{}</code></td><td><code>{:#x}</code></td><td>{}</td></tr>", esc(&ex.name), ex.address, ex.kind);
    }
    let _ = writeln!(o, "</tbody></table></section>");

    // Types, Vtables & Globals panel
    let _ = writeln!(o, "<section id=\"tab-types\" class=\"panel\"><h3>Types ({})</h3>", m.types.len());
    if !m.types.is_empty() {
        let _ = writeln!(o, "<table><thead><tr><th>Name</th><th>Kind</th><th>Size</th><th>Members</th></tr></thead><tbody>");
        for t in &m.types {
            let mems = if t.kind == "enum" {
                t.values.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join(", ")
            } else {
                t.fields.iter().map(|f| format!("+{} {} {}", f.offset, f.ty, f.name)).collect::<Vec<_>>().join("; ")
            };
            let _ = writeln!(
                o,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                esc(&t.name),
                t.kind,
                t.size,
                esc(&mems)
            );
        }
        let _ = writeln!(o, "</tbody></table>");
    }
    if !m.vtables.is_empty() {
        let _ = writeln!(o, "<h3>C++ Virtual Method Tables ({})</h3><table><thead><tr><th>Class</th><th>Bases</th><th>Address</th><th>Methods</th></tr></thead><tbody>", m.vtables.len());
        for vt in &m.vtables {
            let _ = writeln!(
                o,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{:#x}</code></td><td><code>{}</code></td></tr>",
                esc(&vt.class),
                esc(&vt.bases.join(", ")),
                vt.address,
                esc(&vt.methods.join(", "))
            );
        }
        let _ = writeln!(o, "</tbody></table>");
    }
    let _ = writeln!(o, "<h3>Globals ({})</h3><table><thead><tr><th>Name</th><th>Address</th><th>Type</th><th>Initial</th></tr></thead><tbody>", m.globals.len());
    for g in &m.globals {
        let _ = writeln!(
            o,
            "<tr><td><code>{}</code></td><td><code>{:#x}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
            esc(&g.name),
            g.address,
            esc(&g.ty),
            esc(g.initial.as_deref().unwrap_or(""))
        );
    }
    let _ = writeln!(o, "</tbody></table></section>");

    if let Some(ui) = &m.ui {
        let _ = writeln!(o, "<section id=\"tab-ui\" class=\"panel\">");
        let _ = writeln!(
            o,
            "<div class=\"card\" style=\"margin-bottom:14px;\"><strong>UI Kind:</strong> <code>{}</code> | <strong>Frameworks:</strong> <code>{}</code> | <strong>Views:</strong> {} | <strong>Menus:</strong> {} | <strong>Shortcuts:</strong> {} | <strong>Events:</strong> {}</div>",
            esc(&ui.kind),
            esc(&ui.frameworks.join(", ")),
            ui.views.len(),
            ui.menus.len(),
            ui.shortcuts.len(),
            ui.events.len()
        );
        if !ui.views.is_empty() {
            let _ = writeln!(o, "<div class=\"ui-grid\">");
            fn render_ui_widgets(ws: &[crate::ir::UiWidget], o: &mut String) {
                for w in ws {
                    let cls = if matches!(w.role.as_str(), "button" | "link") { " btn" } else { "" };
                    let lbl = w.label.as_deref().unwrap_or(&w.id);
                    let ev = w
                        .events
                        .first()
                        .and_then(|e| e.handler.as_deref())
                        .map(|h| format!(" -&gt; {h}()"))
                        .unwrap_or_default();
                    let _ = writeln!(
                        o,
                        "<div class=\"ui-widget{cls}\"><span>{}</span><span class=\"ui-meta\">{}{ev}</span></div>",
                        esc(lbl),
                        esc(&w.role)
                    );
                    if !w.children.is_empty() {
                        let _ = writeln!(o, "<div style=\"padding-left:14px;display:flex;flex-direction:column;gap:6px;\">");
                        render_ui_widgets(&w.children, o);
                        let _ = writeln!(o, "</div>");
                    }
                }
            }
            for v in &ui.views {
                let tui_cls = if ui.kind == "tui" || v.source.starts_with("tui_") { " tui" } else { "" };
                let _ = writeln!(o, "<div class=\"ui-window{tui_cls}\">");
                let _ = writeln!(
                    o,
                    "<div class=\"ui-titlebar\"><span>{}</span><span style=\"font-weight:400;opacity:0.8;\">{} / {}</span></div><div class=\"ui-body\">",
                    esc(v.title.as_deref().unwrap_or(&v.name)),
                    esc(&v.kind),
                    esc(&v.source)
                );
                render_ui_widgets(&v.widgets, &mut o);
                let _ = writeln!(o, "</div></div>");
            }
            let _ = writeln!(o, "</div>");
        }
        if !ui.menus.is_empty() {
            fn render_menu(items: &[crate::ir::UiMenuItem], o: &mut String) {
                let _ = writeln!(o, "<ul>");
                for i in items.iter().filter(|i| !i.separator) {
                    let key = i.shortcut.as_deref().map_or(String::new(), |k| format!(" <code>{}</code>", esc(k)));
                    let _ = writeln!(o, "<li>{}{key}", esc(&i.label));
                    if !i.children.is_empty() {
                        render_menu(&i.children, o);
                    }
                    let _ = writeln!(o, "</li>");
                }
                let _ = writeln!(o, "</ul>");
            }
            let _ = writeln!(o, "<h3>Menus ({})</h3>", ui.menus.len());
            for menu in &ui.menus {
                let _ = writeln!(o, "<div class=\"card\" style=\"margin-bottom:14px;\"><strong>{}</strong>", esc(&menu.name));
                render_menu(&menu.items, &mut o);
                let _ = writeln!(o, "</div>");
            }
        }
        if !ui.shortcuts.is_empty() {
            let _ = writeln!(o, "<h3>Keyboard Shortcuts ({})</h3><table><thead><tr><th>Keys</th><th>Action</th><th>Command ID</th><th>Handler</th><th>View</th></tr></thead><tbody>", ui.shortcuts.len());
            for sc in &ui.shortcuts {
                let _ = writeln!(
                    o,
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>",
                    esc(&sc.keys),
                    esc(sc.action.as_deref().unwrap_or("")),
                    esc(sc.command_id.as_deref().unwrap_or("")),
                    esc(sc.handler.as_deref().unwrap_or("")),
                    esc(sc.view.as_deref().unwrap_or(""))
                );
            }
            let _ = writeln!(o, "</tbody></table>");
        }
        if !ui.transitions.is_empty() {
            let _ = writeln!(o, "<h3>UX Navigation Transitions ({})</h3><table><thead><tr><th>From</th><th>To</th><th>Trigger</th><th>Via Function</th></tr></thead><tbody>", ui.transitions.len());
            for tr in &ui.transitions {
                let _ = writeln!(
                    o,
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                    esc(&tr.from_view),
                    esc(&tr.to_view),
                    esc(&tr.trigger),
                    esc(tr.via_function.as_deref().unwrap_or(""))
                );
            }
            let _ = writeln!(o, "</tbody></table>");
        }
        let _ = writeln!(o, "</section>");
    }

    if m.help.is_some() || !m.resources.is_empty() {
        let _ = writeln!(o, "<section id=\"tab-resources\" class=\"panel\">");
        if let Some(h) = &m.help {
            for t in &h.topics {
                let _ = writeln!(o, "<div class=\"card\" style=\"margin-bottom:14px;\"><strong>{}</strong>", esc(t.title.as_deref().unwrap_or("")));
                if !t.keywords.is_empty() {
                    let _ = writeln!(o, "<div class=\"ui-meta\">{}</div>", esc(&t.keywords.join("; ")));
                }
                let _ = writeln!(o, "<pre style=\"white-space:pre-wrap;\">{}</pre></div>", esc(&t.text));
            }
        }
        if !m.resources.is_empty() {
            let _ = writeln!(o, "<table><thead><tr><th>Kind</th><th>Name</th><th>Size</th><th>Content</th></tr></thead><tbody>");
            for r in &m.resources {
                let _ = writeln!(
                    o,
                    "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    esc(&r.kind),
                    esc(&r.name),
                    r.size,
                    esc(r.value.as_deref().unwrap_or(""))
                );
            }
            let _ = writeln!(o, "</tbody></table>");
        }
        let _ = writeln!(o, "</section>");
    }

    if let Some(s) = &m.surfaces {
        let _ = writeln!(o, "<section id=\"tab-surfaces\" class=\"panel\">");
        let _ = writeln!(
            o,
            "<div class=\"card\" style=\"margin-bottom:14px;\"><strong>Fabric:</strong> <code>{}</code> | <strong>UI Observability:</strong> <code>{}</code> | <strong>App Model:</strong> <code>{}</code> | <strong>PE Subsystem:</strong> <code>{}</code></div>",
            esc(&s.fabric),
            esc(&s.ui_observability),
            esc(s.app_model.as_deref().unwrap_or("none")),
            esc(s.pe_subsystem.as_deref().unwrap_or("n/a"))
        );
        if !s.ui_observability_reasons.is_empty() {
            let _ = writeln!(o, "<h3>UI Observability Notes</h3><ul>");
            for r in &s.ui_observability_reasons {
                let _ = writeln!(o, "<li>{}</li>", esc(r));
            }
            let _ = writeln!(o, "</ul>");
        }
        if let Some(cli) = &s.cli {
            let _ = writeln!(o, "<h3>CLI Surface</h3><div class=\"card\" style=\"margin-bottom:14px;\">");
            if !cli.notable_flags.is_empty() {
                let _ = writeln!(o, "<div><strong>Notable Automation Flags:</strong> <code>{}</code></div>", esc(&cli.notable_flags.join(" ")));
            }
            if !cli.flags.is_empty() {
                let _ = writeln!(o, "<div><strong>All Flags ({}):</strong> <code>{}</code></div>", cli.flags.len(), esc(&cli.flags.join(" ")));
            }
            if !cli.execution_aliases.is_empty() {
                let _ = writeln!(o, "<div><strong>AppExecutionAliases:</strong> <code>{}</code></div>", esc(&cli.execution_aliases.join(", ")));
            }
            if !cli.cli_siblings.is_empty() {
                let _ = writeln!(o, "<div><strong>CLI Siblings:</strong> <code>{}</code></div>", esc(&cli.cli_siblings.join(", ")));
            }
            let _ = writeln!(o, "</div>");
        }
        if !s.scripting_engines.is_empty() {
            let _ = writeln!(o, "<h3>Embedded Scripting Engines ({})</h3><table><thead><tr><th>Language</th><th>Evidence</th></tr></thead><tbody>", s.scripting_engines.len());
            for e in &s.scripting_engines {
                let _ = writeln!(o, "<tr><td><code>{}</code></td><td><code>{}</code></td></tr>", esc(&e.language), esc(&e.evidence.join(", ")));
            }
            let _ = writeln!(o, "</tbody></table>");
        }
        if !s.plugin_loaders.is_empty() || !s.plugin_paths.is_empty() {
            let _ = writeln!(o, "<h3>Plugin System</h3><div class=\"card\" style=\"margin-bottom:14px;\"><strong>Loaders:</strong> <code>{}</code> | <strong>Paths:</strong> <code>{}</code></div>", esc(&s.plugin_loaders.join(", ")), esc(&s.plugin_paths.join(", ")));
        }
        if !s.ipc_protocols.is_empty() {
            let _ = writeln!(o, "<h3>IPC &amp; Automation Protocols ({})</h3><table><thead><tr><th>Protocol</th><th>Evidence</th></tr></thead><tbody>", s.ipc_protocols.len());
            for ipc in &s.ipc_protocols {
                let _ = writeln!(o, "<tr><td><code>{}</code></td><td>{}</td></tr>", esc(&ipc.protocol), esc(&ipc.evidence));
            }
            let _ = writeln!(o, "</tbody></table>");
        }
        if !s.network_endpoints.is_empty() {
            let _ = writeln!(o, "<h3>Network Endpoints ({})</h3><table><thead><tr><th>Method</th><th>Host</th><th>Path</th><th>Auth</th><th>Response Schema</th><th>Source</th></tr></thead><tbody>", s.network_endpoints.len());
            for ep in &s.network_endpoints {
                let _ = writeln!(
                    o,
                    "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                    esc(&ep.method),
                    esc(ep.host.as_deref().unwrap_or("")),
                    esc(&ep.path),
                    esc(&ep.auth_headers.join(", ")),
                    esc(ep.response_shape.as_deref().unwrap_or("")),
                    esc(&ep.source)
                );
            }
            let _ = writeln!(o, "</tbody></table>");
        }
        let _ = writeln!(o, "</section>");
    }

    if m.security.is_some() || m.protocols.is_some() {
        let _ = writeln!(o, "<section id=\"tab-sec\" class=\"panel\">");
        if let Some(sec) = &m.security {
            if let Some(h) = &sec.hardening {
                let flag = |v: Option<bool>| match v { Some(true) => "enabled", Some(false) => "disabled", None => "n/a" };
                let _ = writeln!(
                    o,
                    "<div class=\"card\" style=\"margin-bottom:14px;\"><strong>Hardening:</strong> PIE <code>{}</code> | NX <code>{}</code> | RELRO <code>{}</code> | Canary <code>{}</code> | CFG <code>{}</code> | Fortify <code>{}</code></div>",
                    flag(h.pie),
                    flag(h.nx),
                    esc(h.relro.as_deref().unwrap_or("n/a")),
                    h.stack_canary.map_or("unknown", |_| flag(h.stack_canary)),
                    flag(h.cfg),
                    flag(h.fortify)
                );
            }
            if !sec.findings.is_empty() {
                let _ = writeln!(o, "<h3>Security Findings ({})</h3><table><thead><tr><th>Rule</th><th>Severity</th><th>Category</th><th>Location</th><th>Message</th></tr></thead><tbody>", sec.findings.len());
                for f in &sec.findings {
                    let _ = writeln!(
                        o,
                        "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                        esc(&f.rule_id),
                        esc(&f.severity),
                        esc(&f.category),
                        esc(f.location.as_deref().unwrap_or("")),
                        esc(&f.message)
                    );
                }
                let _ = writeln!(o, "</tbody></table>");
            }
        }
        if let Some(proto) = &m.protocols {
            if !proto.crypto.is_empty() {
                let _ = writeln!(o, "<h3>Detected Cryptographic Constants ({})</h3><table><thead><tr><th>Algorithm</th><th>Kind</th><th>Evidence</th><th>Offset</th></tr></thead><tbody>", proto.crypto.len());
                for c in &proto.crypto {
                    let _ = writeln!(o, "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{:#x}</code></td></tr>", esc(&c.algorithm), esc(&c.kind), esc(&c.evidence), c.offset);
                }
                let _ = writeln!(o, "</tbody></table>");
            }
            if !proto.certificates.is_empty() {
                let _ = writeln!(o, "<h3>Embedded Certificates ({})</h3><table><thead><tr><th>Kind</th><th>Offset</th><th>Bytes</th></tr></thead><tbody>", proto.certificates.len());
                for c in &proto.certificates {
                    let _ = writeln!(o, "<tr><td>{}</td><td><code>{:#x}</code></td><td>{}</td></tr>", esc(&c.kind), c.offset, c.bytes);
                }
                let _ = writeln!(o, "</tbody></table>");
            }
            if !proto.protobufs.is_empty() {
                let _ = writeln!(o, "<h3>Recovered Protobuf Schemas ({})</h3>", proto.protobufs.len());
                for pb in &proto.protobufs {
                    let mut ptxt = format!("// {}\n", pb.file);
                    if let Some(pkg) = &pb.package {
                        ptxt.push_str(&format!("package {pkg};\n\n"));
                    }
                    for msg in &pb.messages {
                        ptxt.push_str(&format!("message {} {{\n", msg.name));
                        for fld in &msg.fields {
                            let lbl = fld.label.as_deref().map(|l| format!("{l} ")).unwrap_or_default();
                            ptxt.push_str(&format!("  {lbl}{} {} = {};\n", fld.ty, fld.name, fld.number));
                        }
                        ptxt.push_str("}\n");
                    }
                    let _ = writeln!(o, "<pre>{}</pre>", esc(&ptxt));
                }
            }
        }
        let _ = writeln!(o, "</section>");
    }

    let _ = writeln!(
        o,
        "<script>\
function showTab(id,btn){{document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));document.querySelectorAll('.tab').forEach(b=>b.classList.remove('active'));document.getElementById('tab-'+id).classList.add('active');btn.classList.add('active');}}\
function selectFn(i,el){{document.querySelectorAll('.fn-view').forEach(v=>v.style.display='none');document.querySelectorAll('.fn-item').forEach(x=>x.classList.remove('active'));var t=document.getElementById('fn-'+i);if(t)t.style.display='block';el.classList.add('active');}}\
function filterFns(q){{q=q.toLowerCase();document.querySelectorAll('.fn-item').forEach(el=>{{el.style.display=el.dataset.name.indexOf(q)>=0?'flex':'none';}});}}\
</script>\n</body>\n</html>"
    );
    o
}

pub fn render_diff(d: &Diff) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">");
    let _ = writeln!(o, "<title>binspec semantic diff</title>\n<style>{CSS}</style>\n</head>\n<body>");
    let _ = writeln!(
        o,
        "<header><h1>binspec semantic diff</h1><div class=\"meta\">{} -> {} | {}{}</div></header>",
        esc(&d.before.sha256[..d.before.sha256.len().min(12)]),
        esc(&d.after.sha256[..d.after.sha256.len().min(12)]),
        if d.identical { "IDENTICAL" } else { "CHANGED" },
        if d.breaking { " | BREAKING" } else { "" }
    );
    let _ = writeln!(o, "<section class=\"cards\">");
    for (k, v) in [
        ("Unchanged Functions", d.functions.unchanged.to_string()),
        ("Changed Functions", d.functions.changed.len().to_string()),
        ("Added Functions", d.functions.added.len().to_string()),
        ("Removed Functions", d.functions.removed.len().to_string()),
    ] {
        let _ = writeln!(o, "<div class=\"card\"><div class=\"k\">{k}</div><div class=\"v\">{v}</div></div>");
    }
    let _ = writeln!(o, "</section><main style=\"padding:0 24px 24px;\">");
    if d.identical {
        let _ = writeln!(o, "<div class=\"card\">No semantic differences detected.</div>");
    } else {
        if !d.breaking_changes.is_empty() {
            let _ = writeln!(o, "<div class=\"card\" style=\"margin-bottom:14px;\"><h2>Breaking Changes ({})</h2><ul>", d.breaking_changes.len());
            for bc in &d.breaking_changes {
                let _ = writeln!(o, "<li><strong>{}</strong> <code>{}</code>: {}</li>", esc(bc.category), esc(&bc.target), esc(&bc.detail));
            }
            let _ = writeln!(o, "</ul></div>");
        }
        if !d.guessed_signature_changes.is_empty() {
            let _ = writeln!(o, "<div class=\"card\" style=\"margin-bottom:14px;\"><h2>Guessed Signature Changes (not breaking) ({})</h2><ul>", d.guessed_signature_changes.len());
            for gc in &d.guessed_signature_changes {
                let _ = writeln!(
                    o,
                    "<li><code>{}</code>: <code>{}</code> -&gt; <code>{}</code> ({} -&gt; {}; {})</li>",
                    esc(&gc.target),
                    esc(&gc.before),
                    esc(&gc.after),
                    esc(gc.before_from),
                    esc(gc.after_from),
                    esc(&gc.detail)
                );
            }
            let _ = writeln!(o, "</ul></div>");
        }
        for f in &d.functions.changed {
            let _ = writeln!(o, "<div class=\"card\" style=\"margin-bottom:14px;\"><h3><code>{}</code> ({} -> {})</h3>", esc(&f.name), esc(&f.before_address), esc(&f.after_address));
            if let (Some(sb), Some(sa)) = (&f.signature_before, &f.signature_after) {
                let src = match (f.signature_from_before, f.signature_from_after) {
                    (Some(fb), Some(fa)) => format!(" ({fb} -&gt; {fa})"),
                    _ => String::new(),
                };
                let _ = writeln!(o, "<p>Signature: <code>{}</code> -&gt; <code>{}</code>{src}</p>", esc(sb), esc(sa));
            }
            if !f.pseudocode_diff.is_empty() {
                let _ = writeln!(o, "<pre>");
                for line in &f.pseudocode_diff {
                    let cls = if line.starts_with('+') {
                        "diff-add"
                    } else if line.starts_with('-') {
                        "diff-del"
                    } else {
                        "diff-ctx"
                    };
                    let _ = writeln!(o, "<span class=\"{cls}\">{}</span>", esc(line));
                }
                let _ = writeln!(o, "</pre>");
            }
            let _ = writeln!(o, "</div>");
        }
    }
    let _ = writeln!(o, "</main>\n</body>\n</html>");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_and_renders_model_and_diff() {
        let mut m = crate::analyze::empty_model();
        m.format = "ELF".into();
        m.kind = "executable".into();
        m.architecture = "x86_64".into();
        m.sha256 = "0123456789abcdef".into();
        let html = render_model(&m);
        assert!(html.contains("<!DOCTYPE html>") && html.contains("ELF executable (x86_64)"));
        let d = crate::diff::compare(&m, &m);
        let dhtml = render_diff(&d);
        assert!(dhtml.contains("No semantic differences detected."));
    }
}
