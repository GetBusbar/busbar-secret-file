// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The file secret source opens a path (`secret-file/src/lib.rs`), so its manifest must declare the
//! need `filesystem` under `[package.metadata.busbar]` (CI rule S10): file access is allowed by the
//! declared need, never by repository name. The cdylib crate next to it opens no path and declares none.

fn needs_of(manifest: &str) -> Vec<String> {
    let mut in_table = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_table = line == "[package.metadata.busbar]";
            continue;
        }
        if in_table {
            if let Some(rest) = line.strip_prefix("needs") {
                let list = rest.trim_start().trim_start_matches('=').trim();
                return list
                    .trim_start_matches('[')
                    .split(']')
                    .next()
                    .unwrap_or("")
                    .split(',')
                    .map(|s| s.trim().trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }
    Vec::new()
}

#[test]
fn declares_filesystem_need() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../secret-file/Cargo.toml");
    let manifest = std::fs::read_to_string(&path).expect("read secret-file/Cargo.toml");
    assert_eq!(needs_of(&manifest), vec!["filesystem".to_string()]);
}
