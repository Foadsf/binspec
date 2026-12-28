//! Canonical declarative UI/UX XML 1.0 emitter (`-f ui-xml`).

use crate::ir::*;
use std::fmt::Write;

fn esc_attr(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            // An XML reader would turn these into spaces if they were written as they are.
            '\n' | '\r' | '\t' => {
                let _ = write!(o, "&#{};", c as u32);
            }
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o
}

fn render_event(ev: &UiEvent, own: bool, pad: &str, o: &mut String) {
    let _ = write!(o, "{pad}<event trigger=\"{}\"", esc_attr(&ev.trigger));
    // The element around an event says which widget it belongs to.
    if let Some(wid) = ev.widget_id.as_ref().filter(|_| !own) {
        let _ = write!(o, " widget-id=\"{}\"", esc_attr(wid));
    }
    if let (Some(cid), false) = (&ev.command_id, own) {
        let _ = write!(o, " command-id=\"{}\"", esc_attr(cid));
    }
    if let Some(h) = &ev.handler {
        let _ = write!(o, " handler=\"{}\"", esc_attr(h));
    }
    if let Some(a) = ev.handler_address {
        let _ = write!(o, " handler-address=\"{a:#x}\"");
    }
    if let (Some(cid), true) = (&ev.command_id, own) {
        let _ = write!(o, " command-id=\"{}\"", esc_attr(cid));
    }
    if let Some(sf) = ev.source_function.as_ref().filter(|_| !own) {
        let _ = write!(o, " source-function=\"{}\"", esc_attr(sf));
    }
    let _ = writeln!(o, "/>");
}

fn render_properties(properties: &std::collections::BTreeMap<String, String>, pad: &str, o: &mut String) {
    for (k, v) in properties {
        let _ = writeln!(o, "{pad}<property name=\"{}\" value=\"{}\"/>", esc_attr(k), esc_attr(v));
    }
}

fn render_widget(w: &UiWidget, depth: usize, o: &mut String) {
    let pad = "  ".repeat(depth);
    let _ = write!(o, "{pad}<widget id=\"{}\" role=\"{}\"", esc_attr(&w.id), esc_attr(&w.role));
    if let Some(cls) = &w.framework_class {
        let _ = write!(o, " class=\"{}\"", esc_attr(cls));
    }
    if let Some(lbl) = &w.label {
        let _ = write!(o, " label=\"{}\"", esc_attr(lbl));
    }
    if let Some(rid) = &w.resource_id {
        let _ = write!(o, " resource-id=\"{}\"", esc_attr(rid));
    }
    let has_body = w.bounds.is_some() || !w.properties.is_empty() || !w.events.is_empty() || !w.children.is_empty();
    if !has_body {
        let _ = writeln!(o, "/>");
        return;
    }
    let _ = writeln!(o, ">");
    if let Some(b) = &w.bounds {
        let _ = writeln!(
            o,
            "{pad}  <bounds x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" units=\"{}\"/>",
            b.x,
            b.y,
            b.width,
            b.height,
            esc_attr(&b.units)
        );
    }
    render_properties(&w.properties, &format!("{pad}  "), o);
    for ev in &w.events {
        render_event(ev, true, &format!("{pad}  "), o);
    }
    for ch in &w.children {
        render_widget(ch, depth + 1, o);
    }
    let _ = writeln!(o, "{pad}</widget>");
}

fn render_menu_item(item: &UiMenuItem, depth: usize, o: &mut String) {
    let pad = "  ".repeat(depth);
    if item.separator {
        let _ = writeln!(o, "{pad}<separator/>");
        return;
    }
    let _ = write!(o, "{pad}<item label=\"{}\"", esc_attr(&item.label));
    if let Some(cid) = &item.command_id {
        let _ = write!(o, " command-id=\"{}\"", esc_attr(cid));
    }
    if let Some(sc) = &item.shortcut {
        let _ = write!(o, " shortcut=\"{}\"", esc_attr(sc));
    }
    if let Some(h) = &item.handler {
        let _ = write!(o, " handler=\"{}\"", esc_attr(h));
    }
    if let Some(a) = item.handler_address {
        let _ = write!(o, " handler-address=\"{a:#x}\"");
    }
    if item.children.is_empty() && item.properties.is_empty() {
        let _ = writeln!(o, "/>");
    } else {
        let _ = writeln!(o, ">");
        render_properties(&item.properties, &format!("{pad}  "), o);
        for ch in &item.children {
            render_menu_item(ch, depth + 1, o);
        }
        let _ = writeln!(o, "{pad}</item>");
    }
}

pub fn render(m: &Model) -> String {
    let mut o = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let Some(ui) = &m.ui else {
        let _ = writeln!(
            o,
            "<ui-spec version=\"1.0\" kind=\"none\" binary-sha256=\"{}\" generator=\"{}\"/>",
            esc_attr(&m.sha256),
            esc_attr(&m.generator)
        );
        return o;
    };
    let _ = writeln!(
        o,
        "<ui-spec version=\"1.0\" kind=\"{}\" observability=\"{}\" binary-sha256=\"{}\" architecture=\"{}\" os=\"{}\" generator=\"{}\">",
        esc_attr(&ui.kind),
        esc_attr(&ui.observability),
        esc_attr(&m.sha256),
        esc_attr(&m.architecture),
        esc_attr(&m.os),
        esc_attr(&m.generator)
    );
    for note in &ui.observability_notes {
        let _ = writeln!(o, "  <note>{}</note>", esc_attr(note));
    }
    if !ui.frameworks.is_empty() {
        let _ = writeln!(o, "  <frameworks>");
        for fw in &ui.frameworks {
            let _ = writeln!(o, "    <framework name=\"{}\"/>", esc_attr(fw));
        }
        let _ = writeln!(o, "  </frameworks>");
    }
    if !ui.styles.is_empty() {
        let _ = writeln!(o, "  <styles>");
        for st in &ui.styles {
            let _ = write!(o, "    <style name=\"{}\" kind=\"{}\"", esc_attr(&st.name), esc_attr(&st.kind));
            if st.attributes.is_empty() {
                let _ = writeln!(o, "/>");
            } else {
                let _ = writeln!(o, ">");
                for (k, v) in &st.attributes {
                    let _ = writeln!(o, "      <attribute name=\"{}\" value=\"{}\"/>", esc_attr(k), esc_attr(v));
                }
                let _ = writeln!(o, "    </style>");
            }
        }
        let _ = writeln!(o, "  </styles>");
    }
    if !ui.menus.is_empty() {
        let _ = writeln!(o, "  <menus>");
        for menu in &ui.menus {
            let _ = write!(
                o,
                "    <menu id=\"{}\" name=\"{}\" source=\"{}\"",
                esc_attr(&menu.id),
                esc_attr(&menu.name),
                esc_attr(&menu.source)
            );
            if let Some(v) = &menu.view {
                let _ = write!(o, " view=\"{}\"", esc_attr(v));
            }
            let _ = writeln!(o, ">");
            for item in &menu.items {
                render_menu_item(item, 3, &mut o);
            }
            let _ = writeln!(o, "    </menu>");
        }
        let _ = writeln!(o, "  </menus>");
    }
    if !ui.views.is_empty() {
        let _ = writeln!(o, "  <views>");
        for v in &ui.views {
            let _ = write!(
                o,
                "    <view id=\"{}\" name=\"{}\" kind=\"{}\" source=\"{}\"",
                esc_attr(&v.id),
                esc_attr(&v.name),
                esc_attr(&v.kind),
                esc_attr(&v.source)
            );
            if let Some(t) = &v.title {
                let _ = write!(o, " title=\"{}\"", esc_attr(t));
            }
            if let Some(fw) = &v.framework {
                let _ = write!(o, " framework=\"{}\"", esc_attr(fw));
            }
            if let Some(bf) = &v.builder_function {
                let _ = write!(o, " builder-function=\"{}\"", esc_attr(bf));
            }
            let _ = writeln!(o, ">");
            if let Some(b) = &v.bounds {
                let _ = writeln!(
                    o,
                    "      <bounds x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" units=\"{}\"/>",
                    b.x,
                    b.y,
                    b.width,
                    b.height,
                    esc_attr(&b.units)
                );
            }
            render_properties(&v.properties, "      ", &mut o);
            for ev in &v.events {
                render_event(ev, true, "      ", &mut o);
            }
            for w in &v.widgets {
                render_widget(w, 3, &mut o);
            }
            let _ = writeln!(o, "    </view>");
        }
        let _ = writeln!(o, "  </views>");
    }
    if !ui.shortcuts.is_empty() {
        let _ = writeln!(o, "  <shortcuts>");
        for sc in &ui.shortcuts {
            let _ = write!(o, "    <shortcut keys=\"{}\"", esc_attr(&sc.keys));
            if let Some(cid) = &sc.command_id {
                let _ = write!(o, " command-id=\"{}\"", esc_attr(cid));
            }
            if let Some(act) = &sc.action {
                let _ = write!(o, " action=\"{}\"", esc_attr(act));
            }
            if let Some(h) = &sc.handler {
                let _ = write!(o, " handler=\"{}\"", esc_attr(h));
            }
            if let Some(v) = &sc.view {
                let _ = write!(o, " view=\"{}\"", esc_attr(v));
            }
            let _ = writeln!(o, "/>");
        }
        let _ = writeln!(o, "  </shortcuts>");
    }
    if !ui.events.is_empty() {
        let _ = writeln!(o, "  <events>");
        for ev in &ui.events {
            render_event(ev, false, "    ", &mut o);
        }
        let _ = writeln!(o, "  </events>");
    }
    if !ui.transitions.is_empty() {
        let _ = writeln!(o, "  <transitions>");
        for tr in &ui.transitions {
            let _ = write!(
                o,
                "    <transition from=\"{}\" to=\"{}\" trigger=\"{}\"",
                esc_attr(&tr.from_view),
                esc_attr(&tr.to_view),
                esc_attr(&tr.trigger)
            );
            if let Some(vf) = &tr.via_function {
                let _ = write!(o, " via-function=\"{}\"", esc_attr(vf));
            }
            let _ = writeln!(o, "/>");
        }
        let _ = writeln!(o, "  </transitions>");
    }
    let _ = writeln!(o, "</ui-spec>");
    o
}
