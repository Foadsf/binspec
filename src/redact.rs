//! Idempotent secret scrubbing across recovered `Model` artifacts (`--redact-secrets`).
//!
//! Inspired by `websurface.py::scrub_secrets` and `har2api.py::redact_har`:
//! strips JWTs, cloud/API tokens, Authorization header values, URL userinfo credentials,
//! and sensitive query parameters before emitting any specification format.

use crate::ir::{Expr, Model, UiWidget};

pub const REDACTED: &str = "<REDACTED>";

fn is_tok_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn is_b64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

/// Redact secrets in a single string. Idempotent: running twice produces the same output and 0 new hits.
pub fn redact_str(input: &str) -> (String, usize) {
    let mut s = input.to_string();
    let mut count = 0usize;

    // 1. URL userinfo: `scheme://user:pass@host`
    for scheme in ["https://", "http://", "wss://", "ws://", "ftp://", "postgres://", "postgresql://", "mysql://", "redis://", "mongodb://"] {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(scheme) {
            let start = search_from + rel + scheme.len();
            let rest = &s[start..];
            let authority_end = rest.find(['/', '?', '#', ' ', '"', '\'']).unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if let Some(at) = authority.rfind('@') {
                let userinfo = &authority[..at];
                if !userinfo.is_empty() && userinfo != REDACTED && !userinfo.ends_with(REDACTED) {
                    s.replace_range(start..start + at, REDACTED);
                    count += 1;
                    search_from = start + REDACTED.len() + 1;
                    continue;
                }
            }
            search_from = start + authority_end;
        }
    }

    // 2. Authorization Bearer / Basic header values
    for prefix in ["Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "] {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(prefix) {
            let val_start = search_from + rel + prefix.len();
            let rest = &s[val_start..];
            if rest.starts_with(REDACTED) {
                search_from = val_start + REDACTED.len();
                continue;
            }
            let val_len = rest.bytes().take_while(|&b| is_tok_char(b)).count();
            if val_len >= 12 {
                s.replace_range(val_start..val_start + val_len, REDACTED);
                count += 1;
                search_from = val_start + REDACTED.len();
            } else {
                search_from = val_start + val_len;
            }
        }
    }

    // 3. JWTs (`eyJ<hdr>.eyJ<pay>.<sig>`)
    {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find("eyJ") {
            let start = search_from + rel;
            let rest = &s[start..];
            let end = rest.bytes().take_while(|&b| is_b64url_char(b) || b == b'.').count();
            let candidate = &rest[..end];
            let parts: Vec<&str> = candidate.split('.').collect();
            if parts.len() == 3 && parts[0].len() >= 10 && parts[1].len() >= 10 && parts[2].len() >= 10 {
                s.replace_range(start..start + end, REDACTED);
                count += 1;
                search_from = start + REDACTED.len();
            } else {
                search_from = start + 3;
            }
        }
    }

    // 4. Known prefixed API keys / tokens
    const PREFIXES: &[(&str, usize)] = &[
        ("AKIA", 20),
        ("ASIA", 20),
        ("AIza", 35),
        ("ghp_", 24),
        ("gho_", 24),
        ("ghu_", 24),
        ("ghs_", 24),
        ("ghr_", 24),
        ("github_pat_", 30),
        ("sk-ant-", 24),
        ("sk-proj-", 24),
        ("sk-", 24),
        ("rk_live_", 24),
        ("pk_live_", 24),
        ("xoxb-", 24),
        ("xoxp-", 24),
        ("xoxa-", 24),
        ("xoxs-", 24),
    ];
    for &(pfx, min_len) in PREFIXES {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].find(pfx) {
            let start = search_from + rel;
            let prev_ok = start == 0 || !s.as_bytes()[start - 1].is_ascii_alphanumeric();
            if !prev_ok {
                search_from = start + pfx.len();
                continue;
            }
            let rest = &s[start..];
            let len = rest.bytes().take_while(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')).count();
            // A list of such prefixes, as scanners carry it, is not a key.
            let listed = PREFIXES.iter().filter(|p| p.0.len() > 3 && rest[pfx.len()..len.max(pfx.len())].contains(p.0)).count() >= 2;
            if len >= min_len && !listed {
                s.replace_range(start..start + len, REDACTED);
                count += 1;
                search_from = start + REDACTED.len();
            } else {
                search_from = start + pfx.len();
            }
        }
    }

    // 5. Sensitive query/assignment params (`api_key=...`, `token=...`, `secret=...`, `password=...`)
    const PARAM_KEYS: &[&str] =
        &["access_token=", "refresh_token=", "api_key=", "apikey=", "client_secret=", "password=", "passwd=", "secret=", "token=", "auth="];
    for key in PARAM_KEYS {
        let mut search_from = 0usize;
        while let Some(rel) = s[search_from..].to_ascii_lowercase().find(key) {
            let key_start = search_from + rel;
            let prev_ok = key_start == 0 || matches!(s.as_bytes()[key_start - 1], b'?' | b'&' | b' ' | b'\t' | b';' | b',' | b'"' | b'\'');
            let val_start = key_start + key.len();
            if !prev_ok || val_start >= s.len() {
                search_from = val_start;
                continue;
            }
            let rest = &s[val_start..];
            if rest.starts_with(REDACTED) {
                search_from = val_start + REDACTED.len();
                continue;
            }
            let val_len = rest
                .bytes()
                .take_while(|&b| !matches!(b, b'&' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b';' | b',' | b')' | b'}'))
                .count();
            let listed = PARAM_KEYS.iter().any(|k| rest[..val_len].to_ascii_lowercase().contains(k));
            if val_len >= 6 && !listed {
                s.replace_range(val_start..val_start + val_len, REDACTED);
                count += 1;
                search_from = val_start + REDACTED.len();
            } else {
                search_from = val_start + val_len;
            }
        }
    }

    (s, count)
}

fn scrub_opt(opt: &mut Option<String>, total: &mut usize) {
    if let Some(v) = opt {
        let (clean, n) = redact_str(v);
        if n > 0 {
            *v = clean;
            *total += n;
        }
    }
}

fn scrub_in_place(v: &mut String, total: &mut usize) {
    let (clean, n) = redact_str(v);
    if n > 0 {
        *v = clean;
        *total += n;
    }
}

fn scrub_widgets(ws: &mut [UiWidget], total: &mut usize) {
    for w in ws {
        scrub_opt(&mut w.label, total);
        for val in w.properties.values_mut() {
            scrub_in_place(val, total);
        }
        scrub_widgets(&mut w.children, total);
    }
}

fn scrub_items(items: &mut [crate::ir::UiMenuItem], total: &mut usize) {
    for it in items {
        scrub_in_place(&mut it.label, total);
        for p in it.properties.values_mut() {
            scrub_in_place(p, total);
        }
        scrub_items(&mut it.children, total);
    }
}

/// Scrub secrets across every string, expression, UI label, and surface artifact in `m`.
/// Returns total number of redacted occurrences.
pub fn redact_model(m: &mut Model) -> usize {
    let mut total = 0usize;
    for s in &mut m.strings {
        scrub_in_place(&mut s.value, &mut total);
    }
    for g in &mut m.globals {
        scrub_opt(&mut g.initial, &mut total);
    }
    for f in &mut m.functions {
        for s in &mut f.strings {
            scrub_in_place(s, &mut total);
        }
        crate::ir::walk(
            &mut f.body,
            &mut |e| {
                if let Expr::Text(t) = e {
                    scrub_in_place(t, &mut total);
                }
            },
            &mut |_| {},
        );
    }
    if let Some(d) = &mut m.data {
        for s in &mut d.strings {
            scrub_in_place(&mut s.value, &mut total);
        }
    }
    if let Some(ui) = &mut m.ui {
        for v in &mut ui.views {
            scrub_in_place(&mut v.name, &mut total);
            scrub_opt(&mut v.title, &mut total);
            for p in v.properties.values_mut() {
                scrub_in_place(p, &mut total);
            }
            scrub_widgets(&mut v.widgets, &mut total);
        }
        for menu in &mut ui.menus {
            scrub_items(&mut menu.items, &mut total);
        }
        for s in &mut ui.shortcuts {
            scrub_opt(&mut s.action, &mut total);
        }
    }
    if let Some(surf) = &mut m.surfaces {
        for ipc in &mut surf.ipc_protocols {
            scrub_in_place(&mut ipc.evidence, &mut total);
        }
        for ep in &mut surf.network_endpoints {
            scrub_in_place(&mut ep.path, &mut total);
            if let Some(host) = &mut ep.host {
                if let Some(at) = host.rfind('@') {
                    let userinfo = &host[..at];
                    if !userinfo.is_empty() && userinfo != REDACTED {
                        *host = format!("{REDACTED}@{}", &host[at + 1..]);
                        total += 1;
                    }
                }
            }
            scrub_opt(&mut ep.host, &mut total);
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_at_the_end_or_before_other_text_are_no_secrets() {
        for s in ["Authorization: Bearer ", "Bearer é", "token ", "x?token=", "token=é", "password=", "https://é@", "Basic \u{1f600}"] {
            let _ = redact_str(s); // used to run past the end of the text
        }
        assert_eq!(redact_str("Authorization: Bearer ").1, 0);
        assert_eq!(redact_str("x?token=é&y=1").1, 0);
    }

    #[test]
    fn lists_of_patterns_are_not_secrets_but_real_ones_next_to_them_are() {
        assert_eq!(redact_str("AKIAASIAAIzaghp_gho_ghu_ghs_ghr_github_pat_sk-ant-sk-proj-sk-rk_live_pk_live_").1, 0);
        assert_eq!(redact_str("access_token=refresh_token=api_key=apikey=client_secret=password=").1, 0);
        assert_eq!(redact_str(&format!("key {}{}", "AKIA", "IOSFODNN7EXAMPLE")).1, 1);
        assert_eq!(redact_str("?a=1&token=abc123def456").1, 1);
    }
    #[test]
    fn redaction_scrubs_tokens_urls_and_is_idempotent() {
        let sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789 \
                      url=https://admin:s3cr3tPass@db.internal/api?api_key=AKIAIOSFODNN7EXAMPLE&token=ghp_1234567890abcdefghij123456";
        let (once, n1) = redact_str(sample);
        assert!(n1 >= 4, "expected >=4 redactions, got {n1}: {once}");
        assert!(!once.contains("s3cr3tPass"));
        assert!(!once.contains("eyJhbGci"));
        assert!(!once.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!once.contains("ghp_1234567890"));
        assert!(once.contains(REDACTED));

        let (twice, n2) = redact_str(&once);
        assert_eq!(twice, once);
        assert_eq!(n2, 0);
    }
}
