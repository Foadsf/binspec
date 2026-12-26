//! SysML v2 Systems Modeling API JSON emitter (`-f sysml-json`).
//!
//! Produces a deterministic JSON payload with RFC 4122 UUIDv5-style element identifiers
//! derived from `(model.sha256, qualified_name)` so identical inputs yield byte-for-byte
//! identical API graphs on every host.

use crate::ir::Model;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const API_SCHEMA: &str = "sysml-v2-api/1";

#[derive(Serialize)]
struct ApiBundle {
    schema: &'static str,
    generator: String,
    #[serde(rename = "projectId")]
    project_id: String,
    elements: Vec<Element>,
}

#[derive(Serialize)]
struct Element {
    #[serde(rename = "@type")]
    kind: &'static str,
    #[serde(rename = "@id")]
    id: String,
    name: String,
    #[serde(rename = "qualifiedName")]
    qualified_name: String,
    #[serde(rename = "owner", skip_serializing_if = "Option::is_none")]
    owner: Option<Ref>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    client: Vec<Ref>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    supplier: Vec<Ref>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    properties: BTreeMap<&'static str, serde_json::Value>,
}

#[derive(Serialize, Clone)]
struct Ref {
    #[serde(rename = "@id")]
    id: String,
}

fn det_uuid(seed: &str, qualified_name: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"binspec-sysml-v2:");
    h.update(seed.as_bytes());
    h.update(b"::");
    h.update(qualified_name.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h.finalize()[..16]);
    b[6] = (b[6] & 0x0f) | 0x50; // version 5
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn render(m: &Model) -> String {
    let seed = &m.sha256;
    let mut elements = Vec::new();
    let root_qn = "BinarySpecification".to_string();
    let root_id = det_uuid(seed, &root_qn);
    let mut root_props = BTreeMap::new();
    root_props.insert("format", serde_json::json!(m.format));
    root_props.insert("kind", serde_json::json!(m.kind));
    root_props.insert("os", serde_json::json!(m.os));
    root_props.insert("architecture", serde_json::json!(m.architecture));
    root_props.insert("bits", serde_json::json!(m.bits));
    root_props.insert("endianness", serde_json::json!(m.endianness));
    root_props.insert("sha256", serde_json::json!(m.sha256));
    elements.push(Element {
        kind: "Package",
        id: root_id.clone(),
        name: "BinarySpecification".into(),
        qualified_name: root_qn.clone(),
        owner: None,
        body: None,
        client: Vec::new(),
        supplier: Vec::new(),
        properties: root_props,
    });

    let prog_qn = format!("{root_qn}::Program");
    let prog_id = det_uuid(seed, &prog_qn);
    elements.push(Element {
        kind: "PartDefinition",
        id: prog_id.clone(),
        name: "Program".into(),
        qualified_name: prog_qn.clone(),
        owner: Some(Ref { id: root_id.clone() }),
        body: None,
        client: Vec::new(),
        supplier: Vec::new(),
        properties: BTreeMap::new(),
    });

    // Types
    let types_qn = format!("{root_qn}::Types");
    let types_id = det_uuid(seed, &types_qn);
    if !m.types.is_empty() {
        elements.push(Element {
            kind: "Package",
            id: types_id.clone(),
            name: "Types".into(),
            qualified_name: types_qn.clone(),
            owner: Some(Ref { id: root_id.clone() }),
            body: None,
            client: Vec::new(),
            supplier: Vec::new(),
            properties: BTreeMap::new(),
        });
        for t in &m.types {
            let qn = format!("{types_qn}::{}", t.name);
            let mut props = BTreeMap::new();
            props.insert("typeKind", serde_json::json!(t.kind));
            props.insert("byteSize", serde_json::json!(t.size));
            elements.push(Element {
                kind: if t.kind == "enum" { "EnumerationDefinition" } else { "AttributeDefinition" },
                id: det_uuid(seed, &qn),
                name: t.name.clone(),
                qualified_name: qn,
                owner: Some(Ref { id: types_id.clone() }),
                body: None,
                client: Vec::new(),
                supplier: Vec::new(),
                properties: props,
            });
        }
    }

    // Imports
    let mut imp_ids: BTreeMap<&str, String> = BTreeMap::new();
    for imp in &m.imports {
        let lib = imp.library.as_deref().unwrap_or("External");
        let qn = format!("{root_qn}::{lib}::{}", imp.name);
        let id = det_uuid(seed, &qn);
        let mut props = BTreeMap::new();
        props.insert("library", serde_json::json!(lib));
        props.insert("importKind", serde_json::json!(imp.kind));
        if let Some(r) = &imp.returns {
            props.insert("returns", serde_json::json!(r));
        }
        elements.push(Element {
            kind: if imp.kind == "data" { "AttributeDefinition" } else { "ActionDefinition" },
            id: id.clone(),
            name: imp.name.clone(),
            qualified_name: qn,
            owner: Some(Ref { id: root_id.clone() }),
            body: None,
            client: Vec::new(),
            supplier: Vec::new(),
            properties: props,
        });
        imp_ids.insert(imp.name.as_str(), id);
    }

    // Functions
    let mut fn_ids: BTreeMap<&str, String> = BTreeMap::new();
    for f in &m.functions {
        let qn = format!("{prog_qn}::{}", f.name);
        let id = det_uuid(seed, &qn);
        let mut props = BTreeMap::new();
        props.insert("address", serde_json::json!(format!("{:#x}", f.address)));
        props.insert("size", serde_json::json!(f.size));
        props.insert("instructions", serde_json::json!(f.instructions));
        props.insert("cyclomaticComplexity", serde_json::json!(f.cyclomatic_complexity));
        props.insert("recovery", serde_json::json!(f.recovery));
        props.insert("returns", serde_json::json!(f.returns));
        elements.push(Element {
            kind: "ActionDefinition",
            id: id.clone(),
            name: f.name.clone(),
            qualified_name: qn.clone(),
            owner: Some(Ref { id: prog_id.clone() }),
            body: None,
            client: Vec::new(),
            supplier: Vec::new(),
            properties: props,
        });
        for p in &f.parameters {
            let pqn = format!("{qn}::{}", p.name);
            let mut pprops = BTreeMap::new();
            pprops.insert("direction", serde_json::json!("in"));
            pprops.insert("type", serde_json::json!(p.ty));
            elements.push(Element {
                kind: "Feature",
                id: det_uuid(seed, &pqn),
                name: p.name.clone(),
                qualified_name: pqn,
                owner: Some(Ref { id: id.clone() }),
                body: None,
                client: Vec::new(),
                supplier: Vec::new(),
                properties: pprops,
            });
        }
        fn_ids.insert(f.name.as_str(), id);
    }

    // Call-graph Dependency elements
    for f in &m.functions {
        let Some(from_id) = fn_ids.get(f.name.as_str()) else { continue };
        let mut suppliers = Vec::new();
        for c in &f.calls {
            if let Some(tid) = fn_ids.get(c.as_str()) {
                suppliers.push(Ref { id: tid.clone() });
            }
        }
        for u in &f.uses {
            if let Some(tid) = imp_ids.get(u.as_str()) {
                suppliers.push(Ref { id: tid.clone() });
            }
        }
        if !suppliers.is_empty() {
            let dqn = format!("{prog_qn}::dep_{}", f.name);
            elements.push(Element {
                kind: "Dependency",
                id: det_uuid(seed, &dqn),
                name: format!("calls_{}", f.name),
                qualified_name: dqn,
                owner: Some(Ref { id: prog_id.clone() }),
                body: None,
                client: vec![Ref { id: from_id.clone() }],
                supplier: suppliers,
                properties: BTreeMap::new(),
            });
        }
    }

    let bundle = ApiBundle {
        schema: API_SCHEMA,
        generator: m.generator.clone(),
        project_id: det_uuid(seed, "project"),
        elements,
    };
    serde_json::to_string_pretty(&bundle).expect("SysML JSON-API serialization") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysml_json_api_is_deterministic_with_rfc4122_uuids() {
        let mut m = crate::analyze::empty_model();
        m.sha256 = "deadbeef01234567".into();
        m.format = "ELF".into();
        m.architecture = "x86_64".into();
        let a = render(&m);
        let b = render(&m);
        assert_eq!(a, b);
        let v: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(v["schema"], API_SCHEMA);
        assert_eq!(v["projectId"].as_str().unwrap().len(), 36);
        assert_eq!(v["elements"][0]["@type"], "Package");
    }
}
