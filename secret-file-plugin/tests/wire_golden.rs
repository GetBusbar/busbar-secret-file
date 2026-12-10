// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every resolve: a value, every refusal) was recorded from the image before its port
//! to the typed interface, and the image must answer exactly it. A changed byte fails here with the transcript.

// The transcript is the dropped-in image's: the linked row also states D_RESOLVES_OFFLINE (`secret-file` `Secret::OFFLINE`),
// so the golden holds only with `--features dropped-in` (CI tests `--all-features`).
#![cfg(feature = "dropped-in")]

mod golden;

/// The path embedded in the recorded refusal messages.
const DIR: &str = "/tmp/busbar-secret-file-golden";

/// One reference per answer the source gives.
const REFS: [&[u8]; 8] = [
    br#"{"path":"/tmp/busbar-secret-file-golden/value"}"#,
    br#"{"path":"/tmp/busbar-secret-file-golden/empty"}"#,
    br#"{"path":"/tmp/busbar-secret-file-golden/missing"}"#,
    br#"{"path":"/tmp/busbar-secret-file-golden"}"#,
    br#"{"path":" "}"#,
    br#"{"path":"/tmp/x","other":1}"#,
    b"[1]",
    b"{}",
];

#[test]
fn the_wire_is_the_recorded_golden() {
    // Keep the recorded path width so the TLV lengths and padding stay identical.
    let fixture = std::process::Command::new("mktemp")
        .args(["-d", "/tmp/busbar-secret-file-XXXXXX"])
        .output()
        .expect("run mktemp");
    assert!(fixture.status.success());
    let dir = std::str::from_utf8(&fixture.stdout).unwrap().trim_end();
    assert_eq!(dir.len(), DIR.len());
    std::fs::write(format!("{dir}/value"), "file s3cret\n").expect("the value file");
    std::fs::write(format!("{dir}/empty"), "").expect("the empty file");
    let inputs = REFS.map(|r| std::str::from_utf8(r).unwrap().replace(DIR, dir));
    let refs = inputs.each_ref().map(String::as_bytes);
    let plugin = &busbar_secret_file::PLUGIN;
    let mut wire = golden::secret(plugin, b"{}", &refs, |_| Vec::new());
    wire += &golden::secret(plugin, br#"{"x":1}"#, &[], |_| Vec::new());
    std::fs::remove_dir_all(dir).expect("remove the private fixture");
    // Only substitute the literal fixture path in the expected hex transcript.
    let hex_path = |path: &str| {
        path.as_bytes().iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write;
            write!(hex, "{b:02x}").unwrap();
            hex
        })
    };
    let expected = include_str!("wire_golden.txt").replace(&hex_path(DIR), &hex_path(dir));
    assert!(
        wire == std::hint::black_box(expected),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
