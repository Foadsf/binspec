//! Hybrid static + live capture fusion:
//! - `--ui-capture <file.json>`: ingests `appsurface.py` / `surfacekit.py` UIA / AT-SPI / Win32 / TUI / CDP snapshots
//! - `--har <file.har>`: ingests HAR 1.2 network captures (API endpoints with inferred JSON schemas,
//!   auth header names, and server-rendered HTML DOM views + structural landmarks)

use crate::ir::{
    AppSurfaces, Model, NetworkEndpoint, UiEvent, UiMenu, UiMenuItem, UiModel, UiRect, UiShortcut, UiView, UiWidget,
};
use crate::redact::redact_str;
use crate::ui::markup;
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn ensure_ui<'a>(m: &'a mut Model, default_kind: &str) -> &'a mut UiModel {
    m.ui.get_or_insert_with(|| UiModel {
        kind: default_kind.into(),
        observability: "observed".into(),
        observability_notes: Vec::new(),
        fabric: Some(default_kind.into()),
        app_model: None,
        frameworks: Vec::new(),
        views: Vec::new(),
        menus: Vec::new(),
        shortcuts: Vec::new(),
        events: Vec::new(),
        transitions: Vec::new(),
        styles: Vec::new(),
        landmarks: Vec::new(),
    })
}

fn ensure_surfaces<'a>(m: &'a mut Model) -> &'a mut AppSurfaces {
    let default_fabric = m.ui.as_ref().map(|u| u.kind.clone()).unwrap_or_else(|| "cli".into());
    let default_obs = if m.ui.is_some() { "observed" } else { "none_confirmed" };
    m.surfaces.get_or_insert_with(|| AppSurfaces {
        fabric: default_fabric,
        pe_subsystem: None,
        app_model: None,
        app_model_evidence: None,
        ui_observability: default_obs.into(),
        ui_observability_reasons: Vec::new(),
        cli: None,
        scripting_engines: Vec::new(),
        plugin_loaders: Vec::new(),
        plugin_paths: Vec::new(),
        ipc_protocols: Vec::new(),
        network_endpoints: Vec::new(),
        bundle_artifacts: Vec::new(),
    })
}

fn normalize_control_role(raw: &str) -> &'static str {
    let low = raw.to_ascii_lowercase();
    if low.contains("button") || low.contains("pushbutton") {
        "button"
    } else if low.contains("checkbox") || low.contains("check") || low.contains("toggle") {
        "checkbox"
    } else if low.contains("radio") {
        "radio"
    } else if low.contains("edit") || low.contains("textbox") || low.contains("entry") || low.contains("input") {
        "text_input"
    } else if low.contains("text") || low.contains("label") || low.contains("static") {
        "label"
    } else if low.contains("combo") || low.contains("dropdown") {
        "combo"
    } else if low.contains("list") {
        "list"
    } else if low.contains("table") || low.contains("grid") || low.contains("datagrid") {
        "table"
    } else if low.contains("tree") {
        "tree"
    } else if low.contains("slider") || low.contains("trackbar") {
        "slider"
    } else if low.contains("progress") {
        "progress"
    } else if low.contains("tab") {
        "tab"
    } else if low.contains("menuitem") || low.contains("menu_item") {
        "menu_item"
    } else if low.contains("menu") {
        "menu"
    } else if low.contains("toolbar") {
        "toolbar"
    } else if low.contains("status") {
        "status_bar"
    } else if low.contains("image") || low.contains("icon") {
        "image"
    } else if low.contains("link") || low.contains("hyperlink") {
        "link"
    } else if low.contains("canvas") || low.contains("webview") || low.contains("chrome_widget") {
        "canvas"
    } else if low.contains("window") || low.contains("frame") {
        "window"
    } else if low.contains("dialog") {
        "dialog"
    } else if low.contains("pane") || low.contains("panel") || low.contains("group") {
        "panel"
    } else {
        "custom"
    }
}

fn parse_rect(v: &Value) -> Option<UiRect> {
    let obj = v.as_object()?;
    let x = obj.get("x").or_else(|| obj.get("left")).and_then(Value::as_i64)? as i32;
    let y = obj.get("y").or_else(|| obj.get("top")).and_then(Value::as_i64)? as i32;
    let width = obj
        .get("width")
        .or_else(|| obj.get("w"))
        .and_then(Value::as_i64)
        .or_else(|| obj.get("right").and_then(Value::as_i64).map(|r| r - x as i64))? as i32;
    let height = obj
        .get("height")
        .or_else(|| obj.get("h"))
        .and_then(Value::as_i64)
        .or_else(|| obj.get("bottom").and_then(Value::as_i64).map(|b| b - y as i64))? as i32;
    let units = obj.get("units").and_then(Value::as_str).unwrap_or("px").to_string();
    Some(UiRect { x, y, width, height, units })
}

fn parse_capture_widget(v: &Value, seq: &mut usize) -> Option<UiWidget> {
    let obj = v.as_object()?;
    *seq += 1;
    let raw_type = obj
        .get("control_type")
        .or_else(|| obj.get("role"))
        .or_else(|| obj.get("kind"))
        .or_else(|| obj.get("class"))
        .and_then(Value::as_str)
        .unwrap_or("custom");
    let label = obj
        .get("name")
        .or_else(|| obj.get("label"))
        .or_else(|| obj.get("text"))
        .or_else(|| obj.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let id = obj
        .get("automation_id")
        .or_else(|| obj.get("id"))
        .and_then(|x| x.as_str().map(String::from).or_else(|| x.as_i64().map(|n| n.to_string())))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("cap_w_{}", *seq));
    let bounds = obj.get("bounds").or_else(|| obj.get("rect")).and_then(parse_rect);
    let mut properties = BTreeMap::new();
    if let Some(enabled) = obj.get("enabled").and_then(Value::as_bool) {
        properties.insert("enabled".into(), enabled.to_string());
    }
    if let Some(visible) = obj.get("visible").and_then(Value::as_bool) {
        properties.insert("visible".into(), visible.to_string());
    }
    if let Some(patterns) = obj.get("patterns").and_then(Value::as_array) {
        let ps: Vec<&str> = patterns.iter().filter_map(Value::as_str).collect();
        if !ps.is_empty() {
            properties.insert("patterns".into(), ps.join(","));
        }
    }
    let mut children = Vec::new();
    if let Some(kids) = obj.get("children").or_else(|| obj.get("controls")).and_then(Value::as_array) {
        for k in kids {
            if let Some(cw) = parse_capture_widget(k, seq) {
                children.push(cw);
            }
        }
    }
    Some(UiWidget {
        id,
        role: normalize_control_role(raw_type).into(),
        framework_class: Some(raw_type.to_string()),
        label,
        resource_id: obj.get("control_id").and_then(Value::as_i64).map(|n| n.to_string()),
        bounds,
        properties,
        events: Vec::new(),
        children,
    })
}

/// Merge a live `appsurface.py` / `surfacekit.py` UI capture JSON snapshot into `m.ui` and `m.surfaces`.
pub fn merge_ui_capture(m: &mut Model, json_text: &str) -> Result<()> {
    let root: Value = serde_json::from_str(json_text).context("invalid --ui-capture JSON")?;
    let obj = root.as_object().ok_or_else(|| anyhow!("--ui-capture root must be a JSON object"))?;

    let fabric = obj
        .get("fabric")
        .or_else(|| obj.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("gui");
    let framework = obj
        .get("framework")
        .or_else(|| obj.get("app_model"))
        .or_else(|| obj.get("backend"))
        .and_then(Value::as_str)
        .map(String::from);

    let mut new_views: Vec<UiView> = Vec::new();
    let mut new_menus: Vec<UiMenu> = Vec::new();
    let mut new_shortcuts: Vec<UiShortcut> = Vec::new();
    let mut new_landmarks: Vec<String> = Vec::new();
    let mut seq = 0usize;

    // 1. `windows` / `views` array (appsurface UIA / AT-SPI / Win32 harvest)
    for key in ["windows", "views", "toplevel"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            for (i, wv) in arr.iter().enumerate() {
                let Some(wobj) = wv.as_object() else { continue };
                let title = wobj
                    .get("title")
                    .or_else(|| wobj.get("name"))
                    .and_then(Value::as_str)
                    .map(String::from);
                let mut widgets = Vec::new();
                for ckey in ["controls", "elements", "widgets", "children"] {
                    if let Some(carr) = wobj.get(ckey).and_then(Value::as_array) {
                        for c in carr {
                            if let Some(w) = parse_capture_widget(c, &mut seq) {
                                widgets.push(w);
                            }
                        }
                    }
                }
                let vid = wobj
                    .get("id")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("capture_view_{}", i + 1));
                new_views.push(UiView {
                    id: vid.clone(),
                    name: title.clone().unwrap_or(vid),
                    title,
                    kind: wobj.get("kind").and_then(Value::as_str).unwrap_or(if fabric == "tui" { "screen" } else { "window" }).into(),
                    source: "live_capture".into(),
                    framework: framework.clone(),
                    builder_function: None,
                    bounds: wobj.get("bounds").or_else(|| wobj.get("rect")).and_then(parse_rect),
                    widgets,
                });
            }
        }
    }

    // 2. Top-level flat `controls` / `elements` list
    if new_views.is_empty() {
        let mut widgets = Vec::new();
        for ckey in ["controls", "elements"] {
            if let Some(carr) = obj.get(ckey).and_then(Value::as_array) {
                for c in carr {
                    if let Some(w) = parse_capture_widget(c, &mut seq) {
                        widgets.push(w);
                    }
                }
            }
        }
        if !widgets.is_empty() {
            let title = obj.get("title").and_then(Value::as_str).map(String::from);
            new_views.push(UiView {
                id: "capture_main".into(),
                name: title.clone().unwrap_or_else(|| "CapturedWindow".into()),
                title,
                kind: if fabric == "tui" { "screen" } else { "window" }.into(),
                source: "live_capture".into(),
                framework: framework.clone(),
                builder_function: None,
                bounds: None,
                widgets,
            });
        }
    }

    // 3. `hints` map (`{"Exit": "ctrl+x"}` from `surfacekit.harvest_hints`) or `shortcuts` array
    if let Some(hmap) = obj.get("hints").and_then(Value::as_object) {
        for (action, key_v) in hmap {
            if let Some(keys) = key_v.as_str() {
                new_shortcuts.push(UiShortcut {
                    keys: keys.to_string(),
                    command_id: None,
                    action: Some(action.clone()),
                    handler: None,
                    view: Some("live_capture".into()),
                });
            }
        }
    }
    if let Some(sarr) = obj.get("shortcuts").and_then(Value::as_array) {
        for s in sarr {
            if let Some(keys) = s.get("keys").and_then(Value::as_str) {
                new_shortcuts.push(UiShortcut {
                    keys: keys.to_string(),
                    command_id: s.get("command_id").and_then(Value::as_str).map(String::from),
                    action: s.get("action").and_then(Value::as_str).map(String::from),
                    handler: s.get("handler").and_then(Value::as_str).map(String::from),
                    view: Some("live_capture".into()),
                });
            }
        }
    }

    // 4. `menus` / `dropdowns`
    if let Some(marr) = obj.get("menus").and_then(Value::as_array) {
        for (mi, mv) in marr.iter().enumerate() {
            let Some(mobj) = mv.as_object() else { continue };
            let mut items = Vec::new();
            if let Some(iarr) = mobj.get("items").and_then(Value::as_array) {
                for iv in iarr {
                    if let Some(lbl) = iv.get("label").and_then(Value::as_str) {
                        items.push(UiMenuItem {
                            mnemonic: None,
                            traits: Vec::new(),
                            label: lbl.to_string(),
                            command_id: None,
                            shortcut: iv.get("shortcut").and_then(Value::as_str).map(String::from),
                            handler: None,
                            separator: false,
                            children: Vec::new(),
                        });
                    }
                }
            }
            if !items.is_empty() {
                new_menus.push(UiMenu {
                    id: format!("capture_menu_{}", mi + 1),
                    name: mobj.get("name").and_then(Value::as_str).unwrap_or("Captured Menu").into(),
                    source: "live_capture".into(),
                    items,
                });
            }
        }
    }

    // 5. `landmarks` (selectors or anchor text)
    if let Some(larr) = obj.get("landmarks").and_then(Value::as_array) {
        for l in larr {
            if let Some(s) = l.as_str() {
                new_landmarks.push(s.to_string());
            }
        }
    }

    // Link captured widget command_ids to existing statically recovered WM_COMMAND events if present.
    let static_cmd_handlers: BTreeMap<String, String> = m
        .ui
        .as_ref()
        .map(|u| {
            u.events
                .iter()
                .filter_map(|e| Some((e.command_id.clone()?, e.handler.clone()?)))
                .collect()
        })
        .unwrap_or_default();
    fn link_handlers(ws: &mut [UiWidget], map: &BTreeMap<String, String>) {
        for w in ws {
            if let Some(rid) = &w.resource_id {
                if let Some(h) = map.get(rid) {
                    w.events.push(UiEvent {
                        widget_id: Some(w.id.clone()),
                        trigger: "command".into(),
                        command_id: Some(rid.clone()),
                        handler: Some(h.clone()),
                        source_function: None,
                    });
                }
            }
            link_handlers(&mut w.children, map);
        }
    }
    if !static_cmd_handlers.is_empty() {
        for v in &mut new_views {
            link_handlers(&mut v.widgets, &static_cmd_handlers);
        }
    }

    let has_captured_ui = !new_views.is_empty()
        || !new_menus.is_empty()
        || !new_shortcuts.is_empty()
        || !new_landmarks.is_empty();

    if has_captured_ui {
        let ui = ensure_ui(m, fabric);
        if let Some(fw) = framework {
            if !ui.frameworks.contains(&fw) {
                ui.frameworks.push(fw);
            }
        }
        ui.views.extend(new_views);
        ui.menus.extend(new_menus);
        ui.shortcuts.extend(new_shortcuts);
        ui.landmarks.extend(new_landmarks);
        ui.landmarks.sort();
        ui.landmarks.dedup();
        ui.observability = "observed".into();

        let surf = ensure_surfaces(m);
        surf.ui_observability = "observed".into();
        surf.bundle_artifacts.push("live_ui_capture.json".into());
        surf.bundle_artifacts.sort();
        surf.bundle_artifacts.dedup();
    } else if let Some(surf) = m.surfaces.as_mut() {
        surf.bundle_artifacts.push("live_ui_capture.json".into());
        surf.bundle_artifacts.sort();
        surf.bundle_artifacts.dedup();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HAR 1.2 Fusion (`--har <file.har>`)
// ---------------------------------------------------------------------------

/// Compute a concise JSON type skeleton (schema, never live data), matching `har2api.py::shape_of`.
pub fn json_shape(v: &Value, depth: usize) -> String {
    if depth > 4 {
        return "...".into();
    }
    match v {
        Value::Null => "null".into(),
        Value::Bool(_) => "bool".into(),
        Value::Number(n) => if n.is_i64() || n.is_u64() { "int" } else { "float" }.into(),
        Value::String(_) => "str".into(),
        Value::Array(arr) => {
            if let Some(first) = arr.first() {
                format!("[{}]", json_shape(first, depth + 1))
            } else {
                "[]".into()
            }
        }
        Value::Object(map) => {
            let mut parts: Vec<String> = map
                .iter()
                .take(12)
                .map(|(k, val)| format!("{k}: {}", json_shape(val, depth + 1)))
                .collect();
            if map.len() > 12 {
                parts.push(format!("+{} more", map.len() - 12));
            }
            format!("{{{}}}", parts.join(", "))
        }
    }
}

fn normalize_url_path(raw_path: &str) -> String {
    let path_only = raw_path.split('?').next().unwrap_or(raw_path);
    path_only
        .split('/')
        .map(|seg| {
            if !seg.is_empty()
                && (seg.bytes().all(|b| b.is_ascii_digit())
                    || (seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')))
            {
                "{id}"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn extract_html_landmarks(html: &str) -> Vec<String> {
    let mut out = BTreeSet::new();
    for tag in ["nav", "main", "header", "footer", "form", "table", "section"] {
        let needle = format!("<{tag}");
        let mut rest = html;
        while let Some(pos) = rest.find(&needle) {
            let end = rest[pos..].find('>').unwrap_or(rest.len() - pos);
            let open = &rest[pos..pos + end];
            if let Some(idp) = open.find("id=\"") {
                let a = &open[idp + 4..];
                if let Some(e) = a.find('"') {
                    let id = &a[..e];
                    if !id.is_empty() && id.len() <= 48 {
                        out.insert(format!("{tag}#{id}"));
                    }
                }
            } else if let Some(cp) = open.find("class=\"") {
                let a = &open[cp + 7..];
                if let Some(e) = a.find('"') {
                    if let Some(cls) = a[..e].split_whitespace().next() {
                        if cls.len() >= 3 && cls.len() <= 40 && !cls.contains(':') {
                            out.insert(format!("{tag}.{cls}"));
                        }
                    }
                }
            }
            rest = &rest[pos + end..];
        }
    }
    out.into_iter().take(24).collect()
}

/// Merge a HAR 1.2 network capture into `m.surfaces.network_endpoints` and `m.ui` (for HTML pages).
/// Automatically redacts credentials/tokens from URLs and bodies (never stores raw secret values).
pub fn merge_har(m: &mut Model, har_text: &str) -> Result<()> {
    let root: Value = serde_json::from_str(har_text).context("invalid --har JSON")?;
    let entries = root
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("--har file missing log.entries array"))?;

    let mut grouped: BTreeMap<(String, String, String), (BTreeSet<String>, Option<String>, Option<String>)> = BTreeMap::new();
    let mut html_views: Vec<UiView> = Vec::new();
    let mut landmarks: BTreeSet<String> = BTreeSet::new();

    for entry in entries.iter().take(2048) {
        let Some(req) = entry.get("request") else { continue };
        let Some(resp) = entry.get("response") else { continue };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();
        let raw_url = req.get("url").and_then(Value::as_str).unwrap_or("");
        let (safe_url, _) = redact_str(raw_url);
        let Some(after_scheme) = safe_url.split_once("://").map(|x| x.1) else { continue };
        let (host, raw_path) = match after_scheme.find('/') {
            Some(p) => (&after_scheme[..p], &after_scheme[p..]),
            None => (after_scheme, "/"),
        };
        let norm_path = normalize_url_path(raw_path);
        let mime = resp
            .pointer("/content/mimeType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let body_text = resp.pointer("/content/text").and_then(Value::as_str).unwrap_or("");

        // Server-rendered HTML document -> UI view + structural DOM landmarks
        if mime.contains("text/html") && !body_text.is_empty() && html_views.len() < 16 {
            let (clean_html, _) = redact_str(body_text);
            let mk = markup::extract_embedded_markup(clean_html.as_bytes(), &[], &[]);
            for mut v in mk.views {
                v.source = "har_html".into();
                if v.title.is_none() {
                    v.title = Some(format!("{host}{norm_path}"));
                }
                html_views.push(v);
            }
            for lm in extract_html_landmarks(&clean_html) {
                landmarks.insert(lm);
            }
            continue;
        }

        // JSON / API call -> group by (method, host, normalized_path) with schema skeleton
        let is_api = mime.contains("json")
            || norm_path.contains("/api/")
            || norm_path.contains("/v1/")
            || norm_path.contains("/v2/")
            || norm_path.contains("/graphql");
        if !is_api {
            continue;
        }
        let entry_slot = grouped
            .entry((method, host.to_string(), norm_path))
            .or_insert_with(|| (BTreeSet::new(), None, None));

        if let Some(hdrs) = req.get("headers").and_then(Value::as_array) {
            for h in hdrs {
                if let Some(name) = h.get("name").and_then(Value::as_str) {
                    let low = name.to_ascii_lowercase();
                    if matches!(low.as_str(), "authorization" | "x-api-key" | "x-auth-token" | "cookie" | "x-csrf-token") {
                        entry_slot.0.insert(low);
                    }
                }
            }
        }
        if entry_slot.1.is_none() {
            if let Some(req_text) = req.pointer("/postData/text").and_then(Value::as_str) {
                if let Ok(jv) = serde_json::from_str::<Value>(req_text) {
                    entry_slot.1 = Some(json_shape(&jv, 0));
                }
            }
        }
        if entry_slot.2.is_none() && !body_text.is_empty() {
            let trimmed = body_text.trim_start_matches(")]}'").trim();
            if let Ok(jv) = serde_json::from_str::<Value>(trimmed) {
                entry_slot.2 = Some(json_shape(&jv, 0));
            }
        }
    }

    if !html_views.is_empty() || !landmarks.is_empty() {
        let ui = ensure_ui(m, "gui");
        if !ui.frameworks.iter().any(|f| f == "HTML5/Web") {
            ui.frameworks.push("HTML5/Web".into());
        }
        ui.views.extend(html_views);
        ui.landmarks.extend(landmarks);
        ui.landmarks.sort();
        ui.landmarks.dedup();
    }

    let surf = ensure_surfaces(m);
    for ((method, host, path), (auth, req_shape, resp_shape)) in grouped {
        surf.network_endpoints.push(NetworkEndpoint {
            method,
            host: Some(host),
            path,
            source: "har_capture".into(),
            auth_headers: auth.into_iter().collect(),
            request_shape: req_shape,
            response_shape: resp_shape,
        });
    }
    surf.network_endpoints.sort_by(|a, b| (&a.host, &a.path, &a.method).cmp(&(&b.host, &b.path, &b.method)));
    surf.network_endpoints.dedup();
    surf.bundle_artifacts.push("har_capture.har".into());
    surf.bundle_artifacts.sort();
    surf.bundle_artifacts.dedup();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_ui_capture_and_har_into_model() {
        let mut m = crate::analyze::empty_model();
        let cap = r#"{
            "fabric": "gui",
            "framework": "WinUI3",
            "windows": [{
                "title": "Instrument Console",
                "controls": [
                    { "control_type": "ButtonControl", "name": "Start Scan", "automation_id": "btnStart", "enabled": true }
                ]
            }],
            "hints": { "Quit": "ctrl+q" },
            "landmarks": ["nav#sidebar"]
        }"#;
        merge_ui_capture(&mut m, cap).unwrap();
        let ui = m.ui.as_ref().unwrap();
        assert_eq!(ui.observability, "observed");
        assert!(ui.views.iter().any(|v| v.title.as_deref() == Some("Instrument Console") && v.widgets[0].role == "button"));
        assert!(ui.shortcuts.iter().any(|s| s.keys == "ctrl+q" && s.action.as_deref() == Some("Quit")));
        assert!(ui.landmarks.contains(&"nav#sidebar".to_string()));

        let har = r#"{
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.device.local/v1/runs/42?token=secret123456",
                            "headers": [{"name": "Authorization", "value": "Bearer supersecrettoken12345"}],
                            "postData": {"text": "{\"voltage\": 12.5, \"cycles\": 3}"}
                        },
                        "response": {
                            "content": {
                                "mimeType": "application/json",
                                "text": ")]}'\n{\"id\": 42, \"ok\": true}"
                            }
                        }
                    },
                    {
                        "request": {"method": "GET", "url": "https://app.device.local/dashboard"},
                        "response": {
                            "content": {
                                "mimeType": "text/html",
                                "text": "<html><head><title>Device Dashboard</title></head><body><main id=\"dash\"><button>Refresh</button></main></body></html>"
                            }
                        }
                    }
                ]
            }
        }"#;
        merge_har(&mut m, har).unwrap();
        let surf = m.surfaces.as_ref().unwrap();
        assert_eq!(surf.network_endpoints.len(), 1);
        let ep = &surf.network_endpoints[0];
        assert_eq!(ep.path, "/v1/runs/{id}");
        assert_eq!(ep.auth_headers, vec!["authorization".to_string()]);
        assert_eq!(ep.request_shape.as_deref(), Some("{cycles: int, voltage: float}"));
        assert_eq!(ep.response_shape.as_deref(), Some("{id: int, ok: bool}"));
        assert!(m.ui.as_ref().unwrap().landmarks.contains(&"main#dash".to_string()));
        assert!(m.ui.as_ref().unwrap().views.iter().any(|v| v.source == "har_html"));
    }

    #[test]
    fn empty_ui_capture_does_not_claim_observed() {
        let mut m = crate::analyze::empty_model();
        merge_ui_capture(&mut m, r#"{"schema": 2, "query": "demo", "findings": []}"#).unwrap();
        assert!(m.ui.is_none());
    }
}
